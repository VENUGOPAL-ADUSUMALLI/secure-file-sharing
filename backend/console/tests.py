"""
View-level tests for the demonstration console.

Scope: rendering only -- status codes, template selection, and above all
WHICH BANNER each page shows. The underlying crypto and API behaviour is
already covered by vault/tests/ and test_pre_sharing.py and is not re-tested
here.

The load-bearing test in this file is
test_every_page_that_decrypts_shows_exactly_one_banner: it walks every page in
the console and asserts that any page capable of producing plaintext discloses
it with one of the two banners, and that pages showing no banner produce no
plaintext.
"""

import shutil
import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from console.views import BANNER_DEMO_MODE, BANNER_DEMO_SHORTCUT
from vault import services
from vault.models import File, PREGrant, WrappedKey

CONTENT = b"Quarterly financial report - confidential."

# The exact banner copy, asserted verbatim so it cannot be quietly softened.
DEMO_MODE_TEXT = "simulates"
DEMO_MODE_TAG = "Demonstration mode"
SHORTCUT_TAG = "Demo shortcut"
SHORTCUT_TEXT = "the server decrypts this file directly"


class ConsoleTestCase(TestCase):
    """A console with one file per mechanism already uploaded."""

    def setUp(self):
        self.media_root = tempfile.mkdtemp(prefix="console-test-")
        self.addCleanup(shutil.rmtree, self.media_root, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media_root)
        override.enable()
        self.addCleanup(override.disable)

        services.clear_user_cache()
        self.addCleanup(services.clear_user_cache)

        for username in ["alice", "bob", "carol", "dave"]:
            self.client.post("/api/users/", {"username": username}, format="json")

        self.upload("naive", "naive.txt", "alice", "alice,bob,carol")
        self.upload("tree", "tree.txt", "alice", "alice,bob,carol,dave")
        self.upload("pre", "pre.txt", "alice", "bob,carol")

    def upload(self, mechanism, file_id, owner, recipients):
        """Upload through the real client code, exactly as the console does."""
        import owner_client

        from console.transport import InProcessTransport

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

        from console.transport import InProcessTransport

        # The test runner pins ALLOWED_HOSTS to ["testserver"], so allow the
        # host we are simulating a real deployment with.
        with override_settings(ALLOWED_HOSTS=["127.0.0.1", "testserver"]):
            request = RequestFactory().get("/", HTTP_HOST="127.0.0.1:8000")
            transport = InProcessTransport(request)

        self.assertEqual(transport.client.defaults["HTTP_HOST"], "127.0.0.1:8000")

    def test_transport_survives_a_host_it_cannot_resolve(self):
        """A bad Host header must not turn a page into a 500."""
        from django.test import RequestFactory

        from console.transport import InProcessTransport

        with override_settings(ALLOWED_HOSTS=["testserver"]):
            request = RequestFactory().get("/", HTTP_HOST="evil.example.com")
            transport = InProcessTransport(request)   # must not raise

        self.assertEqual(transport.get("/api/files/")[0], 200)

    def test_transport_without_a_request_still_works(self):
        from console.transport import InProcessTransport

        status, body = InProcessTransport().get("/api/files/")
        self.assertEqual(status, 200)

    def test_transport_records_what_crossed_the_wire(self):
        from django.test import RequestFactory

        from console.transport import InProcessTransport

        transport = InProcessTransport(RequestFactory().get("/"))
        transport.get("/api/files/")

        self.assertEqual(transport.exchanges, [("GET", "/api/files/", 200)])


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

    def test_tree_revoke_shows_which_branch_rotated_and_which_did_not(self):
        response = self.client.post(reverse("console:file-detail", args=["tree.txt"]),
                                    {"action": "revoke", "username": "bob"})

        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        self.assertIn("rotated", body)
        self.assertIn("untouched", body)
        self.assertIn("n1", body)
        self.assertIn("n2", body)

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

    def test_share_on_a_tree_file_explains_why_it_cannot(self):
        response = self.client.post(reverse("console:file-detail", args=["tree.txt"]),
                                    {"action": "share", "username": "dave"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "fixed at upload time")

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


class ViewAsShortcutTests(ConsoleTestCase):

    def test_renders_with_the_shortcut_banner_not_the_demonstration_one(self):
        response = self.client.get(reverse("console:view-as-shortcut"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/view_as_shortcut.html")
        self.assertBanner(response, SHORTCUT_TAG, DEMO_MODE_TAG)
        self.assertContains(response, SHORTCUT_TEXT)

    def test_server_side_read_returns_content_under_the_red_banner(self):
        response = self.client.post(reverse("console:view-as-shortcut"),
                                    {"file_id": "naive.txt", "as_user": "carol"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Server returned plaintext")
        self.assertBanner(response, SHORTCUT_TAG, DEMO_MODE_TAG)

    def test_revoked_user_is_denied_here_too(self):
        self.client.post(reverse("console:file-detail", args=["naive.txt"]),
                         {"action": "revoke", "username": "bob"})

        response = self.client.post(reverse("console:view-as-shortcut"),
                                    {"file_id": "naive.txt", "as_user": "bob"})

        self.assertContains(response, "Access Denied")


class MechanismsPageTests(ConsoleTestCase):

    def test_renders_and_defaults_to_naive(self):
        response = self.client.get(reverse("console:mechanisms"))

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "console/mechanisms.html")
        self.assertContains(response, "Naive re-encryption")

    def test_tree_tab_shows_branch_keys(self):
        response = self.client.get(reverse("console:mechanisms"), {"m": "tree"})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "n1")
        self.assertContains(response, "n2")
        self.assertContains(response, "rotates")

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

    def test_every_page_that_decrypts_shows_exactly_one_banner(self):
        """No page may produce plaintext without disclosing how.

        Walks every console page. If the rendered body contains the demo file's
        plaintext, the page must carry one of the two banners -- and never both,
        since they promise different things.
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
            ("GET", reverse("console:view-as-shortcut"), {}),
            ("POST", reverse("console:view-as"), {"file_id": "naive.txt", "as_user": "carol"}),
            ("POST", reverse("console:view-as"), {"file_id": "tree.txt", "as_user": "carol"}),
            ("POST", reverse("console:view-as"), {"file_id": "pre.txt", "as_user": "carol"}),
            ("POST", reverse("console:view-as-shortcut"), {"file_id": "naive.txt", "as_user": "carol"}),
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

                has_mode = DEMO_MODE_TAG in body
                has_shortcut = SHORTCUT_TAG in body

                self.assertFalse(has_mode and has_shortcut,
                                 f"{url} shows BOTH banners -- ambiguous guarantee")

                if plaintext_marker in body:
                    self.assertTrue(
                        has_mode or has_shortcut,
                        f"{url} rendered decrypted plaintext with NO banner disclosing it")

    def test_the_two_banners_are_visually_distinct(self):
        """Different CSS classes, so they can never be confused at a glance.

        Checked against the rendered banner MARKUP, not the raw class name --
        base.html's stylesheet legitimately defines both classes on every page.
        """
        demo = self.client.get(reverse("console:view-as")).content.decode()
        shortcut = self.client.get(reverse("console:view-as-shortcut")).content.decode()

        self.assertIn('class="banner banner-demo-mode"', demo)
        self.assertNotIn('class="banner banner-demo-shortcut"', demo)
        self.assertIn('class="banner banner-demo-shortcut"', shortcut)
        self.assertNotIn('class="banner banner-demo-mode"', shortcut)

        # And the two stylesheet rules really are different colours.
        self.assertIn(".banner-demo-mode { background:#fff8e6", demo)
        self.assertIn(".banner-demo-shortcut { background:#fdeaea", demo)

    def test_banner_names_the_user_being_simulated(self):
        response = self.client.post(reverse("console:view-as"),
                                    {"file_id": "naive.txt", "as_user": "carol"})

        self.assertContains(response, "simulates carol's local device")
