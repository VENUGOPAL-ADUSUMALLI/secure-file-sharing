"""
Unit tests for lkh_tree.py -- the hierarchical key tree on its own.

No Django, no HTTP, no RSA: a member's leaf key is taken straight from the
tree here, where the real system wraps it under the member's RSA public key.
What these tests pin down is the tree's own claims:

  * every member reaches the root key, and nobody else does
  * revoking ANY member locks that member out and nobody else
  * a revocation costs at most 2 * log2(n) key encryptions
  * members can join later, with no rotation; a full tree grows a level
  * a reused leaf is useless to whoever held it before

Run with:  python -m unittest test_lkh_tree -v
"""

import math
import unittest

import lkh_topology as shape
import lkh_tree


def names(count):
    return [f"user{i}" for i in range(count)]


class Group:
    """A tree plus everything the server would store for it."""

    def __init__(self, members):
        self.secret = lkh_tree.new_secret()
        self.tree = lkh_tree.create(members)
        self.links, self.setup_ops = lkh_tree.all_links(self.secret, self.tree)
        # What each member holds on their own device: their leaf key.
        self.held = {name: lkh_tree.leaf_key(self.secret, self.tree, name) for name in members}

    def revoke(self, name):
        self.tree, patch, ops = lkh_tree.revoke(self.secret, self.tree, name)
        self.links = lkh_tree.apply_patch(self.links, patch)
        return patch, ops

    def join(self, name):
        self.tree, patch, ops, grew = lkh_tree.join(self.secret, self.tree, name)
        self.links = lkh_tree.apply_patch(self.links, patch)
        self.held[name] = lkh_tree.leaf_key(self.secret, self.tree, name)
        return patch, ops, grew

    def root(self):
        return lkh_tree.root_key(self.secret, self.tree)

    def climb(self, name, leaf_index=None, height=None):
        """What `name` can reach with the leaf key they hold. None if nothing."""
        leaf_index = self.tree["members"][name] if leaf_index is None else leaf_index
        height = self.tree["height"] if height is None else height
        try:
            ciphertexts = [self.links[upper][lower]
                           for upper, lower in shape.path_steps(leaf_index, height)]
            return lkh_tree.climb(self.held[name], ciphertexts)
        except Exception:
            return None

    def problems(self):
        return shape.structure_problems(
            self.tree["height"], self.tree["members"], self.tree["versions"],
            self.links, {name: "wrap" for name in self.tree["members"]})


class TopologyTests(unittest.TestCase):

    def test_height_is_the_smallest_that_fits(self):
        for count, height in [(1, 0), (2, 1), (3, 2), (4, 2), (5, 3), (8, 3), (9, 4), (1000, 10)]:
            self.assertEqual(shape.height_for(count), height, count)

    def test_a_path_runs_from_the_leaf_to_the_root(self):
        self.assertEqual(shape.path(5, 3), ["0:5", "1:2", "2:1", "3:0"])
        self.assertEqual(shape.path(0, 0), ["0:0"])

    def test_parent_and_children_agree(self):
        for node in ["1:0", "2:3", "5:1"]:
            for child in shape.children(node):
                self.assertEqual(shape.parent(child), node)

    def test_growing_renames_nothing(self):
        """A taller tree contains the shorter one's nodes under the same names."""
        self.assertEqual(shape.path(3, 2), shape.path(3, 3)[:-1])


class BuildTests(unittest.TestCase):

    def test_every_member_reaches_the_root_key(self):
        for count in [1, 2, 3, 5, 8, 13, 100]:
            with self.subTest(members=count):
                group = Group(names(count))
                for name in names(count):
                    self.assertEqual(group.climb(name), group.root())
                self.assertEqual(group.problems(), [])

    def test_a_member_knows_only_log_n_keys(self):
        group = Group(names(100))

        self.assertEqual(len(shape.path(0, group.tree["height"])), 8)   # leaf + 7 above

    def test_an_outsider_with_a_random_key_reaches_nothing(self):
        group = Group(names(8))
        group.held["mallory"] = lkh_tree.new_secret()

        self.assertIsNone(group.climb("mallory", leaf_index=3))

    def test_one_members_leaf_key_does_not_open_another_members_path(self):
        group = Group(names(8))

        self.assertIsNone(group.climb("user0", leaf_index=5))

    def test_two_files_never_share_a_key(self):
        a, b = Group(names(4)), Group(names(4))

        self.assertNotEqual(a.root(), b.root())
        self.assertNotEqual(a.held["user0"], b.held["user0"])

    def test_keys_are_reproducible_from_the_secret_alone(self):
        """The owner's whole state is the secret plus public version numbers."""
        group = Group(names(6))
        rebuilt = lkh_tree.root_key(group.secret, {
            "height": group.tree["height"],
            "members": dict(group.tree["members"]),
            "versions": dict(group.tree["versions"]),
        })

        self.assertEqual(rebuilt, group.root())

    def test_an_empty_group_is_refused(self):
        with self.assertRaises(ValueError):
            lkh_tree.create([])


class RevocationTests(unittest.TestCase):

    def test_any_member_of_a_hundred_can_be_revoked(self):
        """The old prototype could revoke exactly one hardcoded name."""
        for victim in ["user0", "user1", "user37", "user63", "user64", "user99"]:
            with self.subTest(victim=victim):
                group = Group(names(100))
                old_leaf = group.tree["members"][victim]
                old_height = group.tree["height"]
                old_root = group.root()

                group.revoke(victim)

                self.assertNotEqual(group.root(), old_root)
                # The revoked member still HOLDS their old leaf key...
                reached = group.climb(victim, leaf_index=old_leaf, height=old_height)
                # ...and it gets them nowhere near the new root key.
                self.assertNotEqual(reached, group.root())
                for name in names(100):
                    if name != victim:
                        self.assertEqual(group.climb(name), group.root(), name)
                self.assertEqual(group.problems(), [])

    def test_a_revoked_member_cannot_use_any_key_they_ever_knew(self):
        """Not just the leaf: every key on their old path was replaced."""
        group = Group(names(16))
        victim = "user5"
        old = group.tree
        known = [lkh_tree.node_key(group.secret, node, old["versions"][node])
                 for node in shape.path(old["members"][victim], old["height"])]

        group.revoke(victim)

        current = {lkh_tree.node_key(group.secret, node, version)
                   for node, version in group.tree["versions"].items()
                   if node in shape.occupied(group.tree["members"], group.tree["height"])}
        self.assertFalse(current & set(known[1:]), "a key the revoked member knew is still in use")

    def test_revocation_costs_at_most_two_encryptions_per_level(self):
        for count in [2, 5, 16, 100, 1000]:
            with self.subTest(members=count):
                group = Group(names(count))
                height = group.tree["height"]

                _, ops = group.revoke(f"user{count // 2}")

                self.assertLessEqual(ops, 2 * height)
                self.assertLessEqual(ops, 2 * math.ceil(math.log2(count)))

    def test_a_thousand_members_cost_about_twenty_not_a_thousand(self):
        group = Group(names(1000))

        _, ops = group.revoke("user500")

        self.assertLessEqual(ops, 20)      # the tree
        self.assertGreater(999, 40 * ops)  # the naive mechanism re-wraps 999 keys

    def test_only_the_revoked_members_path_changes(self):
        group = Group(names(16))
        before = dict(group.tree["versions"])
        victim_path = set(shape.path(group.tree["members"]["user3"], group.tree["height"]))

        patch, _ = group.revoke("user3")

        self.assertTrue(set(patch["versions"]) <= victim_path)
        for node, version in group.tree["versions"].items():
            if node not in victim_path:
                self.assertEqual(version, before[node], f"{node} should be untouched")

    def test_the_patch_is_small(self):
        """What travels to the server is O(log n), not O(n)."""
        group = Group(names(1000))

        patch, _ = group.revoke("user1")

        self.assertLessEqual(len(patch["versions"]), 10)
        self.assertLessEqual(sum(len(v) for v in patch["links"].values()), 20)

    def test_revoking_everyone_but_one_leaves_a_working_tree(self):
        group = Group(names(8))

        for name in names(8)[1:]:
            group.revoke(name)

        self.assertEqual(group.climb("user0"), group.root())
        self.assertEqual(group.problems(), [])

    def test_revoking_someone_who_is_not_a_member_is_an_error(self):
        group = Group(names(4))

        with self.assertRaises(KeyError):
            group.revoke("mallory")

    def test_several_revocations_in_a_row(self):
        group = Group(names(32))
        gone = ["user3", "user4", "user17", "user31", "user0"]

        for name in gone:
            group.revoke(name)

        for name in names(32):
            if name not in gone:
                self.assertEqual(group.climb(name), group.root())
        self.assertEqual(group.problems(), [])


class JoinTests(unittest.TestCase):

    def test_a_newcomer_takes_a_free_leaf_and_reaches_the_root(self):
        group = Group(names(5))          # height 3: three free leaves
        root_before = group.root()

        _, ops, grew = group.join("newcomer")

        self.assertFalse(grew)
        self.assertEqual(group.root(), root_before, "joining must not rotate the group key")
        self.assertEqual(group.climb("newcomer"), group.root())
        self.assertLessEqual(ops, group.tree["height"])
        self.assertEqual(group.problems(), [])

    def test_joining_changes_nobody_elses_keys(self):
        group = Group(names(5))
        before = dict(group.tree["versions"])
        used_before = shape.occupied(group.tree["members"], group.tree["height"])

        group.join("newcomer")

        for node in used_before:
            self.assertEqual(group.tree["versions"][node], before[node])
        for name in names(5):
            self.assertEqual(group.climb(name), group.root())

    def test_a_full_tree_grows_by_one_level(self):
        group = Group(names(8))          # exactly full at height 3
        old_root = group.root()

        _, ops, grew = group.join("ninth")

        self.assertTrue(grew)
        self.assertEqual(group.tree["height"], 4)
        self.assertNotEqual(group.root(), old_root, "a taller tree has a new root key")
        for name in names(8) + ["ninth"]:
            self.assertEqual(group.climb(name), group.root(), name)
        self.assertEqual(group.problems(), [])

    def test_growing_keeps_every_existing_key(self):
        group = Group(names(8))
        before = dict(group.tree["versions"])

        group.join("ninth")

        for node, version in before.items():
            self.assertEqual(group.tree["versions"][node], version)

    def test_a_group_can_grow_from_one_member_to_many(self):
        group = Group(["owner"])

        for name in names(20):
            group.join(name)

        self.assertEqual(group.tree["height"], 5)
        for name in ["owner"] + names(20):
            self.assertEqual(group.climb(name), group.root(), name)
        self.assertEqual(group.problems(), [])

    def test_a_reused_leaf_is_useless_to_its_previous_occupant(self):
        group = Group(names(4))
        old_leaf, old_height = group.tree["members"]["user2"], group.tree["height"]
        group.revoke("user2")

        group.join("newcomer")

        self.assertEqual(group.tree["members"]["newcomer"], old_leaf)
        self.assertNotEqual(group.held["newcomer"], group.held["user2"])
        self.assertNotEqual(
            group.climb("user2", leaf_index=old_leaf, height=old_height), group.root())
        self.assertEqual(group.climb("newcomer"), group.root())

    def test_someone_who_joined_later_can_be_revoked(self):
        group = Group(names(8))
        group.join("ninth")
        leaf, height = group.tree["members"]["ninth"], group.tree["height"]

        group.revoke("ninth")

        self.assertNotEqual(group.climb("ninth", leaf_index=leaf, height=height), group.root())
        for name in names(8):
            self.assertEqual(group.climb(name), group.root())

    def test_joining_twice_is_an_error(self):
        group = Group(names(4))

        with self.assertRaises(KeyError):
            group.join("user1")


class StructureCheckTests(unittest.TestCase):
    """What the server uses to refuse an incomplete tree -- no keys involved."""

    def test_a_missing_link_is_reported(self):
        group = Group(names(4))
        del group.links["1:0"]["0:1"]

        self.assertTrue(any("user1" in problem for problem in group.problems()))

    def test_two_members_on_one_leaf_is_reported(self):
        group = Group(names(4))
        group.tree["members"]["user1"] = 0

        self.assertTrue(any("share a leaf" in problem for problem in group.problems()))

    def test_a_leaf_outside_the_tree_is_reported(self):
        group = Group(names(4))
        group.tree["members"]["user1"] = 99

        self.assertTrue(any("outside" in problem for problem in group.problems()))

    def test_a_leftover_link_for_an_empty_place_is_reported(self):
        group = Group(names(3))          # leaf 3 is free
        group.links["1:1"]["0:3"] = b"stale"

        self.assertTrue(any("no member is under" in problem for problem in group.problems()))


if __name__ == "__main__":
    unittest.main()
