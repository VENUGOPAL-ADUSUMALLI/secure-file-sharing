"""
The two lookups that keep client work from growing with things it should not.

  * POST /api/users/public-keys/   every member's PUBLIC key in one request,
    instead of one request per member;
  * GET  /api/files/<file_id>/     one file's metadata, instead of listing
    every file on the server to find it.

Both were added after the benchmark showed the cost of doing without them:
revoking one member of a 1,024-member naive group made 1,025 requests.
"""

from vault.models import UserAccount

from .base import CONTENT, VaultAPITestCase


class PublicKeyDirectoryTests(VaultAPITestCase):
    def setUp(self):
        super().setUp()
        self.register("alice", "bob", "carol", "dave", "erin")

    def lookup(self, names, client=None):
        return (client or self.client).post(
            "/api/users/public-keys/", {"usernames": names}, format="json")

    def test_it_returns_every_named_users_public_keys(self):
        response = self.lookup(["bob", "carol"])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.data["keys"]), {"bob", "carol"})
        for name in ("bob", "carol"):
            single = self.client.get(f"/api/users/{name}/public-key/").data
            self.assertEqual(response.data["keys"][name]["public_key_pem"],
                             single["public_key_pem"])
            self.assertEqual(response.data["keys"][name]["umbral_public_key_b64"],
                             single["umbral_public_key_b64"])

    def test_it_is_open_like_the_single_lookup_and_holds_only_public_keys(self):
        response = self.lookup(["alice"])          # self.client is anonymous
        self.assertEqual(response.status_code, 200)
        entry = response.data["keys"]["alice"]
        self.assertEqual(set(entry), {"public_key_pem", "umbral_public_key_b64"})
        self.assertIn("BEGIN PUBLIC KEY", entry["public_key_pem"])
        self.assertNotIn("PRIVATE", str(response.data))

    def test_unknown_names_are_listed(self):
        response = self.lookup(["bob", "nobody", "ghost"])
        self.assertEqual(response.status_code, 400)
        self.assertIn("ghost", response.data["detail"])
        self.assertIn("nobody", response.data["detail"])

    def test_an_empty_request_is_refused(self):
        self.assertEqual(self.lookup([]).status_code, 400)
        self.assertEqual(self.client.post("/api/users/public-keys/", {}, format="json").status_code,
                         400)

    def test_it_costs_one_query_however_many_users(self):
        everyone = list(UserAccount.objects.values_list("username", flat=True))
        with self.assertNumQueries(2):          # "are they all registered?" + the fetch
            self.lookup(everyone)

    def key_lookups(self):
        return [path for _, path, _ in self.transport.sent if "public-key" in path]

    def test_a_group_upload_asks_the_directory_once(self):
        for mechanism in ("naive", "tree"):
            self.transport.sent.clear()
            self.upload(mechanism, f"{mechanism}.pdf", "alice", ["bob", "carol", "dave", "erin"])
            self.assertEqual(self.key_lookups(), ["/api/users/public-keys/"], mechanism)

    def test_a_naive_revocation_asks_the_directory_once(self):
        self.upload("naive", "report.pdf", "alice", ["bob", "carol", "dave", "erin"])
        self.transport.sent.clear()
        self.revoke("naive", "report.pdf", "bob")
        self.assertEqual(self.key_lookups(), ["/api/users/public-keys/"])
        self.assertCanRead("report.pdf", "erin")
        self.assertDenied("report.pdf", "bob")


class FileMetadataTests(VaultAPITestCase):
    def setUp(self):
        super().setUp()
        self.register("alice", "bob")
        self.upload("naive", "a.pdf", "alice", ["bob"])
        self.upload("pre", "b.pdf", "alice", ["bob"])

    def test_it_describes_one_file(self):
        response = self.api("bob").get("/api/files/b.pdf/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["mechanism"], "pre")
        self.assertEqual((response.data["threshold"], response.data["shares"]), (1, 1))
        listing = {f["file_id"]: f for f in self.api("bob").get("/api/files/").data}
        self.assertEqual(response.data, listing["b.pdf"])

    def test_it_holds_no_key_material_and_no_ciphertext(self):
        data = self.api("bob").get("/api/files/a.pdf/").data
        self.assertFalse({"blob_b64", "wrapped_key_b64", "wrapped_keys"} & set(data))
        self.assertNotIn(CONTENT.decode(), str(data))

    def test_a_login_is_required(self):
        self.assertEqual(self.client.get("/api/files/a.pdf/").status_code, 401)

    def test_an_unknown_file_is_not_found(self):
        self.assertEqual(self.api("bob").get("/api/files/nope.pdf/").status_code, 404)

    def test_reading_a_file_by_name_does_not_list_every_file(self):
        self.transport.sent.clear()
        self.assertEqual(self.download("a.pdf", "bob"), CONTENT)
        paths = [path for _, path, _ in self.transport.sent]
        self.assertNotIn("/api/files/", paths)
        self.assertIn("/api/files/a.pdf/", paths)
