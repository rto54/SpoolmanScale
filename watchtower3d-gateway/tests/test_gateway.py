#!/usr/bin/env python3
"""python3 tests/test_gateway.py - vraies requêtes HTTP vers tests/fake_watchtower.py."""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import gateway  # noqa: E402
from fake_watchtower import KEY, Fake  # noqa: E402

TAG = "04:A1:B2:C3:D4:E5:F6"
TAG_PLAIN = "04A1B2C3D4E5F6"
TAG_2 = "04:11:22:33:44:55:66"


class GatewayTest(unittest.TestCase):
    def setUp(self):
        gateway.logging.disable(gateway.logging.CRITICAL)
        self.dir = tempfile.TemporaryDirectory()
        self.fake = Fake()
        threading.Thread(target=self.fake.serve_forever, daemon=True).start()
        self.start()

    def start(self):
        store = gateway.Store(os.path.join(self.dir.name, "g.json"))
        inventory = gateway.Inventory(gateway.Watchtower(self.fake.url, KEY), store)
        self.server = gateway.make_server(("127.0.0.1", 0), inventory, "secret", self.fake.url)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop_gateway(self):
        self.server.shutdown()
        self.server.server_close()

    def tearDown(self):
        self.stop_gateway()
        self.fake.shutdown()
        self.fake.server_close()
        self.dir.cleanup()

    def ask(self, method, path, body=None, headers=None):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.server.server_address[1]}/api/v1/{path}", method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"X-API-Key": "secret"} if headers is None else headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:
                self.headers = answer.headers
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as err:
            self.headers = err.headers
            return err.code, json.loads(err.read())

    def ok(self, *args, **kwargs):
        status, body = self.ask(*args, **kwargs)
        self.assertEqual(status, 200, body)
        return body

    def scan(self, uid):
        return self.ok("POST", "tag/scan", {"uid": uid})["matched_spool_id"]

    def test_key(self):
        self.assertEqual(self.ask("GET", "spool", headers={})[0], 401)
        self.assertEqual(self.ask("GET", "spool", headers={"X-API-Key": "no"})[0], 401)
        self.ok("GET", "spool", headers={"Authorization": "Bearer secret"})
        self.ok("GET", "spool", headers={"Authorization": "Basic dTpzZWNyZXQ="})
        self.ok("GET", "health", headers={})

    def test_measure_subtracts_the_tare(self):
        spool = self.ok("PUT", "spool/1/measure", {"weight": 540})
        self.assertEqual(spool["remaining_weight"], 400)
        self.assertIn("last_used", spool)
        self.assertEqual(self.fake.spools[1]["remaining_weight"], 400)

    def test_measure_below_tare_and_above_full(self):
        self.assertEqual(self.ok("PUT", "spool/1/measure", {"weight": 100})["remaining_weight"], 0)
        spool = self.ok("PUT", "spool/1/measure", {"weight": 1240})
        self.assertEqual((spool["remaining_weight"], spool["initial_weight"]), (1100, 1100))

    def test_measure_without_tare(self):
        self.assertEqual(self.ask("PUT", "spool/3/measure", {"weight": 900})[0], 409)
        self.assertEqual(self.fake.spools[3]["remaining_weight"], 1000)
        self.ok("PATCH", "spool/3", {"spool_weight": 250})
        self.assertEqual(self.ok("PUT", "spool/3/measure", {"weight": 900})["remaining_weight"], 650)

    def test_tare_of_the_filament_counts(self):
        filament = self.ok("GET", "spool/3")["filament"]
        self.ok("PATCH", f"filament/{filament['id']}", {"spool_weight": 250})
        self.assertEqual(self.ok("PUT", "spool/3/measure", {"weight": 900})["remaining_weight"], 650)

    def test_sealed_stock_is_left_alone(self):
        self.ok("PATCH", "filament/%d" % self.ok("GET", "spool/5")["filament"]["id"], {"spool_weight": 140})
        self.assertEqual(self.ask("PUT", "spool/5/measure", {"weight": 900})[0], 422)
        self.assertEqual(self.ask("PATCH", "spool/5", {"remaining_weight": 9})[0], 422)
        self.assertEqual(self.ask("POST", "spool/5/tag", {"uid": TAG})[0], 422)
        self.assertEqual(self.fake.spools[5]["remaining_weight"], 1000)

    def test_bad_weights_never_reach_watchtower(self):
        for bad in ("612", True, -1, 1e9):
            self.assertEqual(self.ask("PATCH", "spool/1", {"remaining_weight": bad})[0], 422)
        self.assertEqual(self.ask("PUT", "spool/1/measure", {})[0], 422)
        self.assertEqual(self.fake.spools[1]["remaining_weight"], 612.5)

    def test_tags(self):
        self.ok("POST", "spool/1/tag", {"uid": TAG})
        self.assertEqual(self.fake.spools[1]["integration_tag_uid"], TAG_PLAIN)
        self.ok("POST", "spool/1/tag", {"uid": TAG})
        self.ok("POST", "spool/1/tag", {"uid": TAG_2})
        self.assertEqual((self.scan(TAG.lower()), self.scan(TAG_2), self.scan("04FF")), (1, 1, None))
        status, body = self.ask("POST", "spool/2/tag", {"uid": TAG_2})
        self.assertEqual((status, body["spool_id"]), (409, 1))
        # Le deuxième tag prend la place unique de Watchtower.
        self.ok("DELETE", f"spool/1/tag/{TAG_PLAIN}")
        self.assertEqual((self.scan(TAG), self.scan(TAG_2)), (None, 1))
        self.assertEqual(self.fake.spools[1]["integration_tag_uid"], gateway.normalise_uid(TAG_2))
        self.assertEqual(self.ask("DELETE", f"spool/1/tag/{TAG_PLAIN}")[0], 404)

    def test_bambu_spool_a_printer_has_read(self):
        self.assertEqual(self.scan("A1:B2:C3:D4"), 3)
        self.assertEqual(self.scan("0123456789abcdef0123456789abcdef"), 3)
        self.assertEqual(self.ask("DELETE", "spool/3/tag/A1B2C3D4")[0], 409)

    def test_foreign_identifier_is_kept(self):
        self.fake.spools[1]["integration_tag_uid"] = "shelf-label-7"
        self.assertEqual(self.ok("GET", "spool/1")["tags"], [])
        self.ok("POST", "spool/1/tag", {"uid": TAG})
        self.assertEqual(self.fake.spools[1]["integration_tag_uid"], "shelf-label-7")
        self.assertEqual(self.scan(TAG), 1)

    def test_archive(self):
        def active():
            return [s["id"] for s in self.ok("GET", "spool?allow_archived=false")]
        self.assertEqual(active(), [1, 2, 3, 5])
        self.assertTrue(self.ok("PATCH", "spool/1", {"remaining_weight": 0.0, "archived": True})["archived"])
        self.assertEqual(active(), [2, 3, 5])
        self.assertEqual(len(self.ok("GET", "spool?allow_archived=true")), 5)
        self.assertFalse(self.ok("PATCH", "spool/4", {"archived": False, "remaining_weight": 540})["archived"])
        self.assertEqual(active(), [2, 3, 4, 5])
        self.fake.spools[1]["status"] = "in_use"            # reprise dans Watchtower
        self.assertFalse(self.ok("GET", "spool/1")["archived"])

    def test_dried_location_price_extra(self):
        when = "2026-10-01T12:34:56.000Z"
        spool = self.ok("PATCH", "spool/1", {"extra": {"last_dried": json.dumps(when), "nfc_id": '"AB"'},
                                             "location": None, "price": 18.0})
        self.assertEqual(json.loads(spool["extra"]["last_dried"]), when)
        self.assertEqual(json.loads(spool["extra"]["nfc_id"]), "AB")
        self.assertNotIn("location", spool)
        self.assertEqual((self.fake.spools[1]["last_dried"], self.fake.spools[1]["cost"]), ("2026-10-01", 18.0))
        self.fake.spools[1]["last_dried"] = "2026-11-05"    # changé dans Watchtower : c'est lui qui compte
        self.assertEqual(json.loads(self.ok("GET", "spool/1")["extra"]["last_dried"]), "2026-11-05T00:00:00Z")
        spool = self.ok("PATCH", "spool/1", {"extra": {"last_dried": '""', "nfc_id": '""'}})
        self.assertEqual(spool["extra"], {})

    def test_new_spool(self):
        vendor = self.ok("POST", "vendor", {"name": "Prusament", "empty_spool_weight": 190})
        filament = self.ok("POST", "filament", {
            "name": "Galaxy Blue", "vendor_id": vendor["id"], "material": "PETG", "density": 1.27, "diameter": 1.75,
            "multi_color_hexes": "0011AA,FFFFFF", "article_number": "X-1", "external_id": "ext"})
        for query in ('external_id="ext"', 'article_number="X-1"', 'vendor.name="Prusament"&material="PETG"'):
            hits = self.ok("GET", "filament?" + query.replace('"', "%22"))
            self.assertEqual([f["id"] for f in hits], [filament["id"]])
        spool = self.ok("POST", "spool", {"filament_id": filament["id"], "initial_weight": 1000, "remaining_weight": 850})
        self.assertEqual((spool["id"], spool["filament"]["id"], spool["remaining_weight"]), (6, filament["id"], 850))
        raw = self.fake.spools[6]
        self.assertEqual((raw["manufacturer"], raw["material_type"], raw["color"], raw["color_hex"], raw["sku"]),
                         ("Prusament", "PETG", "Galaxy Blue", "#0011AA", "X-1"))

    def test_copy_of_a_spool(self):
        source = self.ok("GET", "spool/1")
        copy = self.ok("POST", "spool", {"filament_id": source["filament"]["id"], "initial_weight": 1000})
        self.assertEqual(copy["filament"], source["filament"])
        self.assertEqual(self.fake.spools[copy["id"]]["variant"], "Matte")

    def test_restart_keeps_what_watchtower_cannot(self):
        self.ok("POST", "spool/1/tag", {"uid": TAG})
        self.ok("POST", "spool/1/tag", {"uid": TAG_2})
        self.ok("PATCH", "spool/2", {"archived": True})
        before = self.ok("GET", "spool?allow_archived=true")
        self.stop_gateway()
        self.start()
        self.assertEqual(self.ok("GET", "spool?allow_archived=true"), before)

    def test_watchtower_refuses(self):
        self.fake.refuse = (429, "RATE_LIMITED", {"Retry-After": "7"})
        self.assertEqual(self.ask("GET", "spool/1")[0], 429)
        self.assertEqual(self.headers["Retry-After"], "7")
        self.assertEqual(self.ask("GET", "health")[0], 200)
        self.fake.refuse = (401, "UNAUTHENTICATED", {})      # pas la clé de la balance
        self.assertEqual(self.ask("GET", "spool/1")[0], 502)

    def test_failed_write_changes_nothing_here(self):
        self.fake.refuse = (503, "", {})
        self.assertEqual(self.ask("PATCH", "spool/1", {"archived": True, "remaining_weight": 0})[0], 503)
        self.fake.refuse = None
        self.assertFalse(self.ok("GET", "spool/1")["archived"])

    def test_no_database_and_no_redirect(self):
        self.assertEqual(self.ask("GET", "external/manufacturer")[0], 404)
        self.assertEqual(self.ask("GET", "external/filament/search?limit=1")[0], 404)


if __name__ == "__main__":
    unittest.main()
