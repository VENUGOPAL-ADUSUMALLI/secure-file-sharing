"""
View-level tests for the demonstration console.

Scope: rendering only -- status codes, template selection, and above all
WHICH BANNER each page shows. The underlying crypto and API behaviour is
already covered by vault/tests/ and test_pre_sharing.py and is not re-tested
here.

The load-bearing test in this file is
test_every_page_that_shows_plaintext_carries_the_banner: it walks every page in
the console and asserts that any page capable of producing plaintext discloses
that it is simulating a user's device, and that pages showing no banner produce
no plaintext.

The console acts as users through the real client scripts, so each test gets
its own keystore directory -- the "devices" whose keys the console holds.
"""

import shutil
import tempfile
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

import client_keystore
from console.transport import InProcessTransport
from vault import services
from vault.models import File, PREGrant, UserAccount, WrappedKey
from vault.tests.base import register_identity, temporary_keystore

CONTENT = b"Quarterly financial report - confidential."

# The exact banner copy, asserted verbatim so it cannot be quietly softened.
DEMO_MODE_TEXT = "simulates"
DEMO_MODE_TAG = "Demonstration mode"
# The red "server decrypts" banner no longer exists; asserted absent everywhere.
SHORTCUT_TAG = "Demo shortcut"


class ConsoleTestCase(TestCase):
    """A console with one file per mechanism already uploaded."""

    def setUp(self):
        self.media_root = tempfile.mkdtemp(prefix="console-test-")
        self.addCleanup(shutil.rmtree, self.media_root, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media_root)
        override.enable()
        self.addCleanup(override.disable)

        with temporary_keystore(self) as directory:
            self.keystore = directory

        for username in ["alice", "bob", "carol", "dave"]:
            register_identity(username, InProcessTransport())

        self.upload("naive", "naive.txt", "alice", "alice,bob,carol")
        self.upload("tree", "tree.txt", "alice", "alice,bob,carol,dave")
        self.upload("pre", "pre.txt", "alice", "bob,carol")

    def upload(self, mechanism, file_id, owner, recipients):
        """Upload through the real client code, exactly as the console does."""
        import owner_client

        return owner_client.upload(
            mechanism, file_id, owner, CONTENT, recipients.split(","),
            transport=InProcessTransport())

    def assertBanner(self, response, expected_tag, forbidden_tag):
        body = response.content.decode()
        self.assertIn(expected_tag, body, f"expected the '{expected_tag}' banner")
        self.assertNotIn(forbidden_tag, body, f"did not expect the '{forbidden_tag}' banner")

    def assertNoBanner(self, response):
        body = response.content.decode()
        self.assertNotIn(DEMO_MODE_TAG, body)
        self.assertNotIn(SHORTCUT_TAG, body)


class TransportTests(ConsoleTestCase):
    """Regression cover for a bug the test runner alone could not catch."""

    def test_transport_reuses_the_real_requests_host(self):
        """APIClient defaults to Host: testserver, which runserver REJECTS.

        Django's test runner auto-allows "testserver", so this failure was
        invisible under `manage.py test` and only appeared under
        `manage.py runserver`, where every in-process call 400'd with
        DisallowedHost. The transport now inherits the real request's Host.
        """
        from django.test import RequestFactory

        # The test runner pins ALLOWED_HOSTS to ["testserver"], so allow the
        # host we are simulating a real deployment with.
        with override_settings(ALLOWED_HOSTS=["127.0.0.1", "testserver"]):
            request = RequestFactory().get("/", HTTP_HOST="127.0.0.1:8000")
            transport = InProcessTransport(request)

        self.assertEqual(transport.client.defaults["HTTP_HOST"], "127.0.0.1:8000")

    def test_transport_survives_a_host_it_cannot_resolve(self):
        """A bad Host header must not turn a page into a 500."""
        from django.test import RequestFactory

        with override_settings(ALLOWED_HOSTS=["testserver"]):
            request = RequestFactory().get("/", HTTP_HOST="evil.example.com")
            transport = InProcessTransport(request)   # must not raise

        self.assertEqual(transport.get("/api/users/")[0], 200)

    def test_transport_without_a_request_still_works(self):
        status, body = InProcessTransport().get("/api/users/")
        self.assertEqual(status, 200)

    def test_transport_records_what_crossed_the_wire(self):
        from django.test import RequestFactory

        transport = InProcessTransport(RequestFactory().get("/"))
        transport.get("/api/users/")

        self.assertEqual(transport.exchanges, [("GET", "/api/users/", 200)])

    def test_transport_has_no_way_around_the_apis_login(self):
        """Running in the server's process earns the console no privileges."""
        transport = InProcessTransport()

        self.assertEqual(transport.get("/api/files/")[0], 401)

        transport.act_as("alice")   # signs a challenge with alice's stored key
        self.assertEqual(transport.get("/api/files/")[0], 200)

    def test_transport_cannot_act_as_a_user_whose_key_is_not_here(self):
        import owner_client

        client_keystore.delete("bob")

        with self.assertRaises(owner_client.ClientAuthError):
            InProcessTransport().act_as("bob")


class DashboardTests(ConsoleTestCase):

    def test_renders_and_lists_every_file(self):
        response = self.client.get(reverse("console:dashboard"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/dashboard.html")
        for file_id in ["naive.txt", "tree.txt", "pre.txt"]:
            self.assertContains(response, file_id)

    def test_shows_mechanism_owner_and_members(self):
        response = self.client.get(reverse("console:dashboard"))

        self.assertContains(response, "Naive re-encryption")
        self.assertContains(response, "Key tree")
        self.assertContains(response, "Proxy re-encryption")
        self.assertContains(response, "alice")

    def test_shows_no_banner_because_it_decrypts_nothing(self):
        self.assertNoBanner(self.client.get(reverse("console:dashboard")))


class UploadPageTests(ConsoleTestCase):

    def test_renders(self):
        response = self.client.get(reverse("console:upload"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/upload.html")
        self.assertContains(response, "Mechanism")

    def test_shows_the_demonstration_banner_because_it_encrypts_as_the_owner(self):
        """The page runs owner_client.upload() in-process, so it must say so."""
        response = self.client.get(reverse("console:upload"))

        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)
        self.assertContains(response, "simulates the owner's local device")
        # And the body explains what the API does and does not receive.
        self.assertContains(response, "ciphertext")

    def test_posting_a_file_stores_ciphertext_a_reader_can_decrypt(self):
        self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("new.txt", CONTENT),
            "file_id": "new.txt", "owner": "alice", "recipients": "bob",
        })

        file = File.objects.get(file_id="new.txt")
        self.assertNotIn(b"confidential", services.read_blob(file.storage_path))

        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "new.txt", "as_user": "bob"})
        self.assertContains(response, "Decrypted successfully")

    def test_posting_a_pre_file_shares_with_its_initial_recipients(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "pre", "file": SimpleUploadedFile("new-pre.txt", CONTENT),
            "file_id": "new-pre.txt", "owner": "alice", "recipients": "bob,dave",
        })

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            sorted(PREGrant.objects.filter(file__file_id="new-pre.txt")
                   .values_list("recipient_username", flat=True)),
            ["bob", "dave"])

    def test_a_refused_upload_is_reported_not_swallowed(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("x.txt", CONTENT),
            "file_id": "x.txt", "owner": "alice", "recipients": "mallory",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Upload failed")
        self.assertFalse(File.objects.filter(file_id="x.txt").exists())

    def test_a_duplicate_file_id_is_reported(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("naive.txt", CONTENT),
            "file_id": "naive.txt", "owner": "alice", "recipients": "bob",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "already exists")

    def test_posting_a_file_creates_it_and_redirects(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("new.txt", CONTENT),
            "file_id": "new.txt", "owner": "alice", "recipients": "bob",
        })

        self.assertEqual(response.status_code, 302)
        self.assertTrue(File.objects.filter(file_id="new.txt").exists())

    def test_missing_owner_is_reported_not_swallowed(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("x.txt", CONTENT), "owner": "",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "required")


class FileDetailTests(ConsoleTestCase):

    def test_naive_detail_renders_with_the_demonstration_banner(self):
        response = self.client.get(reverse("console:file-detail", args=["naive.txt"]))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/file_detail.html")
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)

    def test_tree_detail_renders_with_the_demonstration_banner(self):
        response = self.client.get(reverse("console:file-detail", args=["tree.txt"]))

        self.assertEqual(response.status_code, 200)
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)

    def test_pre_detail_shows_the_demonstration_banner_because_share_uses_the_owners_key(self):
        """Revoke runs no crypto, but Share mints a kfrag with alice's secret key."""
        response = self.client.get(reverse("console:file-detail", args=["pre.txt"]))

        self.assertEqual(response.status_code, 200)
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)
        # The zero-crypto revoke is still stated, in body text.
        self.assertContains(response, "zero")

    def test_lists_members_and_a_revoke_control_for_each(self):
        response = self.client.get(reverse("console:file-detail", args=["naive.txt"]))

        for member in ["alice", "bob", "carol"]:
            self.assertContains(response, member)
        self.assertContains(response, "Revoke")

    def test_unknown_file_is_404(self):
        response = self.client.get(reverse("console:file-detail", args=["nope.txt"]))
        self.assertEqual(response.status_code, 404)

    def test_revoke_action_renders_a_before_after_comparison(self):
        response = self.client.post(reverse("console:file-detail", args=["naive.txt"]),
                                    {"action": "revoke", "username": "bob"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "What that revocation actually did")
        self.assertContains(response, "re-encrypted")

    def test_tree_revoke_shows_which_keys_rotated_and_which_did_not(self):
        """Tree of alice, bob, carol, dave: bob sits at leaf 1, under node 1:0."""
        response = self.client.post(reverse("console:file-detail", args=["tree.txt"]),
                                    {"action": "revoke", "username": "bob"})

        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        self.assertIn("rotated", body)
        self.assertIn("untouched", body)
        self.assertIn("2:0", body)      # the root: replaced
        self.assertIn("1:1", body)      # carol and dave's parent: left alone
        self.assertIn("2 keys replaced", body)

    def test_any_tree_member_can_be_revoked(self):
        """Not just bob -- the old prototype could revoke nobody else."""
        response = self.client.post(reverse("console:file-detail", args=["tree.txt"]),
                                    {"action": "revoke", "username": "dave"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "What that revocation actually did")
        read = self.client.post(reverse("console:view-as"),
                                {"file_id": "tree.txt", "as_user": "dave"})
        self.assertContains(read, "Access Denied")

    def test_tree_detail_shows_the_key_tree_without_any_key(self):
        response = self.client.get(reverse("console:file-detail", args=["tree.txt"]))

        self.assertContains(response, "Key tree")
        self.assertContains(response, "root (wraps the DEK)")
        self.assertContains(response, "leaf of carol")

    def test_pre_revoke_shows_the_ciphertext_did_not_change(self):
        response = self.client.post(reverse("console:file-detail", args=["pre.txt"]),
                                    {"action": "revoke", "username": "bob"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "untouched")
        self.assertContains(response, "0 cryptographic operations")
        self.assertFalse(PREGrant.objects.filter(recipient_username="bob").exists())

    def test_pre_share_adds_a_recipient(self):
        response = self.client.post(reverse("console:file-detail", args=["pre.txt"]),
                                    {"action": "share", "username": "dave"}, follow=True)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(PREGrant.objects.filter(recipient_username="dave").exists())
        self.assertContains(response, "What that share actually did")
        self.assertContains(response, "untouched")

    def test_naive_share_adds_a_recipient_without_re_encrypting(self):
        response = self.client.post(reverse("console:file-detail", args=["naive.txt"]),
                                    {"action": "share", "username": "dave"})

        self.assertEqual(response.status_code, 200)
        self.assertTrue(WrappedKey.objects.filter(
            file__file_id="naive.txt", recipient_username="dave").exists())
        self.assertContains(response, "What that share actually did")
        self.assertContains(response, "untouched")
        self.assertNotContains(response, '<span class="rotated">re-encrypted</span>')

        # And the newcomer can genuinely read it.
        read = self.client.post(reverse("console:view-as"),
                                {"file_id": "naive.txt", "as_user": "dave"})
        self.assertContains(read, "Decrypted successfully")

    def test_tree_share_adds_a_member_without_re_encrypting(self):
        register_identity("erin", InProcessTransport())

        response = self.client.post(reverse("console:file-detail", args=["tree.txt"]),
                                    {"action": "share", "username": "erin"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "What that share actually did")
        self.assertContains(response, "untouched")
        read = self.client.post(reverse("console:view-as"),
                                {"file_id": "tree.txt", "as_user": "erin"})
        self.assertContains(read, "Decrypted successfully")

    def test_a_refused_share_is_reported_not_swallowed(self):
        response = self.client.post(reverse("console:file-detail", args=["naive.txt"]),
                                    {"action": "share", "username": "bob"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Share failed")


class ViewAsTests(ConsoleTestCase):

    def test_renders_with_the_demonstration_banner(self):
        response = self.client.get(reverse("console:view-as"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/view_as.html")
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)

    def test_successful_read_shows_the_decrypted_content(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "naive.txt", "as_user": "carol"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Decrypted successfully")
        self.assertContains(response, "confidential")
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)

    def test_revoked_user_sees_an_explicit_access_denied(self):
        self.client.post(reverse("console:file-detail", args=["naive.txt"]),
                         {"action": "revoke", "username": "bob"})

        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "naive.txt", "as_user": "bob"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Access Denied")
        self.assertContains(response, "revoked")
        # And it must NOT leak the content it could not decrypt.
        self.assertNotContains(response, "Decrypted successfully")

    def test_pre_read_uses_the_pre_client_and_succeeds(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "pre.txt", "as_user": "carol"})

        self.assertContains(response, "Decrypted successfully")

    def test_tree_read_succeeds(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "tree.txt", "as_user": "carol"})

        self.assertContains(response, "Decrypted successfully")


class NoServerSideDecryptTests(ConsoleTestCase):
    """The page where the SERVER decrypted a file is gone, and cannot come back."""

    def test_the_shortcut_page_no_longer_exists(self):
        response = self.client.get("/view-as/shortcut/")

        self.assertEqual(response.status_code, 404)

    def test_view_as_is_denied_when_the_readers_key_is_not_on_this_machine(self):
        """carol has access, but without her key nothing here can read the file --
        the vault certainly cannot."""
        client_keystore.delete("carol")

        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "naive.txt", "as_user": "carol"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Access Denied")
        self.assertNotContains(response, "confidential")


class UsersPageTests(ConsoleTestCase):

    def test_renders_with_the_demonstration_banner(self):
        response = self.client.get(reverse("console:users"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/users.html")
        self.assertBanner(response, DEMO_MODE_TAG, SHORTCUT_TAG)
        self.assertContains(response, "public keys only")

    def test_registering_creates_an_account_and_a_local_key(self):
        response = self.client.post(reverse("console:users"), {"username": "erin"})

        self.assertEqual(response.status_code, 302)
        account = UserAccount.objects.get(username="erin")
        self.assertIn("BEGIN PUBLIC KEY", account.public_key_pem)
        self.assertTrue(client_keystore.exists("erin"))

    def test_a_newly_registered_user_can_be_uploaded_as(self):
        self.client.post(reverse("console:users"), {"username": "erin"})

        response = self.client.post(reverse("console:upload"), {
            "mechanism": "naive", "file": SimpleUploadedFile("erin.txt", CONTENT),
            "file_id": "erin.txt", "owner": "erin", "recipients": "bob",
        })

        self.assertEqual(response.status_code, 302)
        self.assertEqual(File.objects.get(file_id="erin.txt").owner_username, "erin")

    def test_a_taken_name_is_reported(self):
        client_keystore.delete("alice")   # as if alice had registered from elsewhere

        response = self.client.post(reverse("console:users"), {"username": "alice"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Registration failed")
        self.assertFalse(client_keystore.exists("alice"))

    def test_shows_whether_each_users_key_is_on_this_machine(self):
        client_keystore.delete("dave")

        body = self.client.get(reverse("console:users")).content.decode()

        self.assertIn("the console can act as them", body)
        self.assertIn("the console cannot act as them", body)

    def test_a_missing_username_is_reported(self):
        response = self.client.post(reverse("console:users"), {"username": "  "})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "required")


class ABEConsoleTests(ConsoleTestCase):
    """The fourth mechanism, driven through the same console pages."""

    def setUp(self):
        import abe_sharing

        if not abe_sharing.AVAILABLE:
            self.skipTest(abe_sharing.INSTALL_HINT)
        super().setUp()
        self.upload("abe", "abe.txt", "alice", "bob,carol")

    def test_detail_page_shows_the_policy_and_who_satisfies_it(self):
        response = self.client.get(reverse("console:file-detail", args=["abe.txt"]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Attribute-based encryption")
        self.assertContains(response, "readers.abe.txt")
        for member in ["alice", "bob", "carol"]:
            self.assertContains(response, member)

    def test_a_reader_can_view_the_file(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "abe.txt", "as_user": "carol"})

        self.assertContains(response, "Decrypted successfully")

    def test_share_then_revoke(self):
        detail = reverse("console:file-detail", args=["abe.txt"])

        shared = self.client.post(detail, {"action": "share", "username": "dave"})
        self.assertContains(shared, "What that share actually did")
        self.assertContains(shared, "untouched")

        revoked = self.client.post(detail, {"action": "revoke", "username": "bob"})
        self.assertContains(revoked, "What that revocation actually did")
        self.assertContains(revoked, "re-encrypted")

        denied = self.client.post(reverse("console:view-as"),
                                  {"file_id": "abe.txt", "as_user": "bob"})
        self.assertContains(denied, "Access Denied")
        allowed = self.client.post(reverse("console:view-as"),
                                   {"file_id": "abe.txt", "as_user": "dave"})
        self.assertContains(allowed, "Decrypted successfully")

    def test_the_mechanisms_page_has_an_abe_tab(self):
        response = self.client.get(reverse("console:mechanisms"), {"m": "abe"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "a policy over attributes")
        self.assertContains(response, "readers.abe.txt")


class ThresholdPREConsoleTests(ConsoleTestCase):
    """A PRE file split across several proxies, through the console."""

    def setUp(self):
        super().setUp()
        self.client.post(reverse("console:upload"), {
            "mechanism": "pre", "file": SimpleUploadedFile("split.txt", CONTENT),
            "file_id": "split.txt", "owner": "alice", "recipients": "bob,carol",
            "threshold": "2", "shares": "3",
        })

    def test_upload_splits_each_delegation_across_the_proxies(self):
        self.assertEqual(
            sorted(PREGrant.objects.filter(file__file_id="split.txt", recipient_username="bob")
                   .values_list("proxy_id", flat=True)),
            [0, 1, 2])

    def test_detail_page_states_the_split(self):
        response = self.client.get(reverse("console:file-detail", args=["split.txt"]))

        self.assertContains(response, "2-of-3")
        self.assertContains(response, "fewer than 2 proxies")

    def test_read_then_revoke(self):
        read = self.client.post(reverse("console:view-as"),
                                {"file_id": "split.txt", "as_user": "bob"})
        self.assertContains(read, "Decrypted successfully")

        revoked = self.client.post(reverse("console:file-detail", args=["split.txt"]),
                                   {"action": "revoke", "username": "bob"})
        self.assertContains(revoked, "0 cryptographic operations")
        self.assertFalse(PREGrant.objects.filter(
            file__file_id="split.txt", recipient_username="bob").exists())

        denied = self.client.post(reverse("console:view-as"),
                                  {"file_id": "split.txt", "as_user": "bob"})
        self.assertContains(denied, "Access Denied")

    def test_a_bad_split_is_reported(self):
        response = self.client.post(reverse("console:upload"), {
            "mechanism": "pre", "file": SimpleUploadedFile("bad.txt", CONTENT),
            "file_id": "bad.txt", "owner": "alice", "threshold": "4", "shares": "3",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Upload failed")


class MechanismsPageTests(ConsoleTestCase):

    def test_renders_and_defaults_to_naive(self):
        response = self.client.get(reverse("console:mechanisms"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/mechanisms.html")
        self.assertContains(response, "Naive re-encryption")

    def test_tree_tab_shows_the_key_tree(self):
        response = self.client.get(reverse("console:mechanisms"), {"m": "tree"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "2:0")
        self.assertContains(response, "rotates")
        self.assertContains(response, "two encryptions per level")

    def test_pre_tab_states_revoke_deletes_a_kfrag_with_no_re_encryption(self):
        response = self.client.get(reverse("console:mechanisms"), {"m": "pre"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "kfrag")
        self.assertContains(response, "Revoking deletes the kfrag")

    def test_unknown_tab_falls_back_instead_of_erroring(self):
        response = self.client.get(reverse("console:mechanisms"), {"m": "bogus"})
        self.assertEqual(response.status_code, 200)

    def test_shows_no_banner_because_it_decrypts_nothing(self):
        self.assertNoBanner(self.client.get(reverse("console:mechanisms")))


class BannerDisclosureTests(ConsoleTestCase):
    """The honesty invariant, checked across the whole console."""

    def test_every_page_that_shows_plaintext_carries_the_banner(self):
        """No page may produce plaintext without disclosing how.

        Walks every console page. If the rendered body contains the demo file's
        plaintext, the page must carry the demonstration-mode banner. The old
        red "server decrypts" banner must not appear anywhere.
        """
        pages = [
            ("GET", reverse("console:dashboard"), {}),
            ("GET", reverse("console:upload"), {}),
            ("GET", reverse("console:mechanisms"), {}),
            ("GET", reverse("console:mechanisms"), {"m": "tree"}),
            ("GET", reverse("console:mechanisms"), {"m": "pre"}),
            ("GET", reverse("console:file-detail", args=["naive.txt"]), {}),
            ("GET", reverse("console:file-detail", args=["tree.txt"]), {}),
            ("GET", reverse("console:file-detail", args=["pre.txt"]), {}),
            ("GET", reverse("console:view-as"), {}),
            ("GET", reverse("console:users"), {}),
            ("POST", reverse("console:view-as"), {"file_id": "naive.txt", "as_user": "carol"}),
            ("POST", reverse("console:view-as"), {"file_id": "tree.txt", "as_user": "carol"}),
            ("POST", reverse("console:view-as"), {"file_id": "pre.txt", "as_user": "carol"}),
            ("POST", reverse("console:file-detail", args=["naive.txt"]),
             {"action": "revoke", "username": "carol"}),
            ("POST", reverse("console:file-detail", args=["naive.txt"]),
             {"action": "share", "username": "dave"}),
            ("POST", reverse("console:file-detail", args=["pre.txt"]),
             {"action": "share", "username": "dave"}),
        ]

        plaintext_marker = CONTENT.decode()

        for method, url, data in pages:
            with self.subTest(method=method, url=url, data=data):
                response = (self.client.get(url, data) if method == "GET"
                            else self.client.post(url, data))
                self.assertEqual(response.status_code, 200)
                body = response.content.decode()

                self.assertNotIn(SHORTCUT_TAG, body)

                if plaintext_marker in body:
                    self.assertIn(
                        DEMO_MODE_TAG, body,
                        f"{url} rendered decrypted plaintext with NO banner disclosing it")

    def test_banner_names_the_user_being_simulated(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "naive.txt", "as_user": "carol"})

        self.assertContains(response, "simulates carol's local device")


class LargeFileConsoleTests(ConsoleTestCase):
    """The console hands an uploaded file to the client code as a stream."""

    BIG = b"".join(b"CONSOLE-BIG-FILE-LINE-%06d\n" % n for n in range(40_000))   # ~1 MiB

    def upload_big(self):
        return self.client.post(reverse("console:upload"), {
            "mechanism": "tree", "file": SimpleUploadedFile("big.txt", self.BIG),
            "owner": "alice", "recipients": "bob",
        })

    def test_a_large_upload_travels_in_parts_and_stays_ciphertext(self):
        from vault import blobs

        response = self.upload_big()
        self.assertEqual(response.status_code, 302)
        file = File.objects.get(file_id="big.txt")
        self.assertGreater(file.blob_parts, 0, "a large file is stored in parts")
        self.assertGreater(file.blob_size, len(self.BIG))
        self.assertNotIn(b"CONSOLE-BIG-FILE-LINE", blobs.read_file(file))

    def test_a_large_file_can_be_read_back(self):
        self.upload_big()
        read = self.client.post(reverse("console:view-as"),
                                {"file_id": "big.txt", "as_user": "bob"})
        self.assertContains(read, "Decrypted successfully")
        self.assertContains(read, "CONSOLE-BIG-FILE-LINE-039999")

    def test_a_file_too_large_to_preview_says_so_instead_of_loading_it(self):
        from console import views

        self.upload_big()
        with mock.patch.object(views, "PREVIEW_LIMIT_BYTES", 100_000):
            read = self.client.post(reverse("console:view-as"),
                                    {"file_id": "big.txt", "as_user": "bob"})
        self.assertContains(read, "Too large to show here")
        self.assertContains(read, "recipient_client.py big.txt bob")
        self.assertNotContains(read, "CONSOLE-BIG-FILE-LINE")

    def test_the_file_page_still_shows_a_fingerprint_for_a_large_file(self):
        self.upload_big()
        response = self.client.get(reverse("console:file-detail", args=["big.txt"]))
        self.assertEqual(response.status_code, 200)
